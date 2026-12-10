"""Calibra las 88 fotos: alinea cada foto con su grupo, saca la máscara de la tela y la zona imprimible.
Uso: python3 -I calibrar.py <carpeta_zip> <carpeta_salida>"""
import sys,json,os
import numpy as np
from PIL import Image
from scipy import ndimage as ndi
from skimage.registration import phase_cross_correlation
from skimage.color import rgb2lab
SRC,OUT=sys.argv[1],sys.argv[2]
cat=json.load(open(os.path.join(SRC,'catalogo.json')))
groups={}
for c in cat: groups.setdefault((c['modelo'],c['vista']),[]).append(c)
# medidas físicas de la zona de impresión (cm) por modelo
PRINT={'hombre':(30,40),'mujer':(28,37),'nino':(22,29),'nina':(21,28)}
calib={}
def largest(m):
    lab,n=ndi.label(m)
    if n==0: return m
    s=ndi.sum(m,lab,range(1,n+1));return lab==(1+int(np.argmax(s)))
for (mod,vis),items in sorted(groups.items()):
    rgbs=[np.asarray(Image.open(os.path.join(SRC,c['archivo'])).convert('RGB')).astype(np.float32) for c in items]
    H,W=rgbs[0].shape[:2]
    grays=[r.mean(2) for r in rgbs]
    # alinear con la foto blanca usando la cabeza y el fondo de arriba (no cambian con el color)
    top=int(H*.22);ref=grays[0][:top]
    shifts=[]
    for g in grays:
        sh,_,_=phase_cross_correlation(ref,g[:top],upsample_factor=1)
        shifts.append((int(round(sh[0])),int(round(sh[1]))))
    al=[np.roll(np.roll(r,s[0],0),s[1],1) for r,s in zip(rgbs,shifts)]
    sd=np.stack(al).std(0).mean(2)
    m=sd>22
    m=ndi.binary_opening(m,iterations=2);m=ndi.binary_closing(m,iterations=4);m=largest(m);m=ndi.binary_fill_holes(m)
    for c,r,s in zip(items,rgbs,shifts):
        mi=np.roll(np.roll(m,-s[0],0),-s[1],1)
        # afinar por foto: en playeras de color se quita lo que no se parece al color de la tela
        core=ndi.binary_erosion(mi,iterations=12)
        lab=rgb2lab(r[::2,::2]/255.0);core2=core[::2,::2];mi2=mi[::2,::2]
        med=np.median(lab[core2],axis=0);chroma=np.hypot(med[1],med[2])
        if chroma>12:
            dab=np.hypot(lab[...,1]-med[1],lab[...,2]-med[2])
            keep=dab<max(18,chroma*.55)
            keep=ndi.binary_closing(keep,iterations=2)
            mi2=mi2&keep;mi2=ndi.binary_opening(mi2,iterations=1);mi2=largest(mi2);mi2=ndi.binary_fill_holes(mi2)
        # zona imprimible: torso entre cuello y dobladillo
        ys,xs=np.where(mi2);h2,w2=mi2.shape
        cx=int(np.median(xs));col=np.where(mi2[:,max(0,cx-3):cx+4].any(1))[0]
        collar=col.min();hem=col.max()
        widths=[(y,np.where(mi2[y])[0]) for y in range(collar,hem)]
        # el torso es la parte donde ya no hay mangas: buscar la anchura mínima estable debajo de las axilas
        wv=np.array([ (w.max()-w.min()) if len(w) else 0 for _,w in widths]);n=len(wv)
        a,b=int(n*.35),int(n*.65);torso=np.median(wv[a:b])
        tl=np.median([w.min() for _,w in widths[a:b]]);tr=np.median([w.max() for _,w in widths[a:b]])
        pw,ph=PRINT[mod];zw=torso*.66;zh=zw*ph/pw
        top_=collar+torso*(.11 if vis=='frente' else .09)
        zh=min(zh,(hem-top_)*.9);zw=zh*pw/ph
        zx=(tl+tr)/2-zw/2
        key=f"{mod}/{vis}/{c['color']}"
        calib[key]={'zona':[round(zx/w2,5),round(top_/h2,5),round(zw/w2,5),round(zh/h2,5)],'cm':[pw,ph],
                    'torso':[round(tl/w2,5),round(tr/w2,5)],'cuello':round(collar/h2,5),'dobladillo':round(hem/h2,5),'w':W,'h':H}
        os.makedirs(os.path.join(OUT,'mascaras',mod,vis),exist_ok=True)
        mm=ndi.gaussian_filter(mi2.astype(np.float32),.8)
        Image.fromarray((np.clip(mm,0,1)*255).astype(np.uint8)).save(os.path.join(OUT,'mascaras',mod,vis,c['color']+'.png'),optimize=True)
    print(mod,vis,'desplazamientos',shifts)
json.dump(calib,open(os.path.join(OUT,'calibracion.json'),'w'),indent=0)
print('listo',len(calib))
